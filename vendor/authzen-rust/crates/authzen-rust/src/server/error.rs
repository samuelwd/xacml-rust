//! The errors that a PDP answers with.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::ParseError;

/// The kinds of [`Error`], each with an HTTP status.
///
/// The specification lists 400, 401, 403, and 500 ([section 10.1.2]). The
/// others are those of HTTP for conditions that the specification doesn't
/// mention.
///
/// [section 10.1.2]: https://openid.net/specs/authorization-api-1_0.html#section-10.1.2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// 400: the request isn't valid.
    BadRequest,
    /// 401: the PEP isn't authenticated.
    Unauthorized,
    /// 403: the PEP may not use this API. It isn't a denial of the access
    /// request, which is a [`Decision`](crate::Decision).
    Forbidden,
    /// 404: there is no such path, or the PDP doesn't have this API.
    NotFound,
    /// 405: the path needs another method.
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
    /// 501: the PDP can't answer this search completely.
    NotImplemented,
    /// 503: the PDP is at its limit of concurrent requests.
    Unavailable,
}

impl ErrorCode {
    /// The HTTP status.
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

    /// The `code` in the body of the response, for example `bad_request`.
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
/// The PEP gets the code and the message. It doesn't get the
/// [source](std::error::Error::source), which is for your logs: every error
/// response has its `Error` in the extensions of the [`http::Response`].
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
    /// An error of any kind.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Error {
        Error {
            code,
            message: message.into(),
            retry_after: None,
            source: None,
        }
    }

    /// [`ErrorCode::BadRequest`]: the request isn't one that this PDP accepts.
    pub fn bad_request(message: impl Into<String>) -> Error {
        Error::new(ErrorCode::BadRequest, message)
    }

    /// [`ErrorCode::Unauthorized`]: there are no credentials, or they aren't
    /// valid.
    pub fn unauthorized() -> Error {
        Error::new(
            ErrorCode::Unauthorized,
            "the request has no valid credentials",
        )
    }

    /// [`ErrorCode::Forbidden`]: the PEP is known, and may not use this API.
    pub fn forbidden(message: impl Into<String>) -> Error {
        Error::new(ErrorCode::Forbidden, message)
    }

    /// [`ErrorCode::Internal`]: the PDP can't decide. The PEP reads the
    /// message, so put details in the [source](Self::with_source).
    pub fn internal(message: impl Into<String>) -> Error {
        Error::new(ErrorCode::Internal, message)
    }

    /// [`ErrorCode::NotImplemented`]: the PDP can't answer this search
    /// completely.
    pub fn not_implemented(message: impl Into<String>) -> Error {
        Error::new(ErrorCode::NotImplemented, message)
    }

    /// Adds the cause, which the PEP doesn't get.
    #[must_use]
    pub fn with_source(
        mut self,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Error {
        self.source = Some(Arc::from(source.into()));
        self
    }

    /// Sets the `Retry-After` header of the response, rounded up to seconds, for
    /// example to when the PEP is below its rate again. Without it,
    /// [`ErrorCode::TooManyRequests`] and [`ErrorCode::Unavailable`] have 1
    /// second, and the others no header. A denial in a batch has none.
    #[must_use]
    pub fn with_retry_after(mut self, wait: Duration) -> Error {
        self.retry_after = Some(wait);
        self
    }

    /// The seconds in the `Retry-After` header.
    pub(super) fn retry_after(&self) -> Option<u64> {
        let wait = self.retry_after?;
        let more = u64::from(wait.subsec_nanos() > 0);
        Some(wait.as_secs().saturating_add(more))
    }

    /// The kind of error.
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// The message that the PEP gets.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Puts the place of the error before its message.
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
