//! The errors of the client.

use std::fmt;
use std::sync::Arc;

use crate::{InvalidUrl, ParseError};

/// The reason why an operation of the client failed.
///
/// No error is a decision, so deny access. Neither [`Display`](fmt::Display)
/// nor [`Debug`] shows your credentials or the body of a response. `Debug`
/// shows the request ID and the error of your function for bearer tokens, so
/// keep secrets out of both.
///
/// [`source`](std::error::Error::source) returns the underlying error, if there
/// is one. An error of the HTTP library can contain bytes that the PDP sent.
#[derive(Clone)]
pub struct Error {
    kind: ErrorKind,
    request_id: Option<String>,
    message: Option<String>,
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

/// The kinds of [`Error`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A setting of the client isn't valid.
    Configuration(String),
    /// The request can't be sent, for example because it has no evaluations.
    Request(String),
    /// The metadata of the PDP has no endpoint for this API.
    NotOffered,
    /// Your function for bearer tokens failed.
    Token,
    /// The client couldn't connect to the PDP. This includes TLS errors, and
    /// connections that took longer than
    /// [`connect_timeout`](super::ClientBuilder::connect_timeout).
    Connect,
    /// The whole call took longer than the timeout.
    Timeout,
    /// The connection failed before the response was complete. The blocking
    /// client also returns it if your function for bearer tokens panics.
    Transport,
    /// The PDP responded with a redirect, which the client never follows.
    Redirect(u16),
    /// The PDP responded with a status other than 200 that isn't a redirect.
    /// [`Error::message`] contains the start of the body, as far as it arrived.
    Status(u16),
    /// The response doesn't have exactly one `Content-Type`, or its media type
    /// isn't `application/json` in UTF-8.
    ContentType,
    /// The response is larger than the limit.
    ResponseTooLarge,
    /// The response has no `X-Request-ID`. [`RequestIdCheck::IfPresent`]
    /// accepts such a response.
    ///
    /// [`RequestIdCheck::IfPresent`]: super::RequestIdCheck::IfPresent
    NoRequestId,
    /// The `X-Request-ID` of the response differs from the one in the request.
    /// Only [`RequestIdCheck::Off`] accepts such a response.
    ///
    /// [`RequestIdCheck::Off`]: super::RequestIdCheck::Off
    OtherRequestId,
    /// The body of the response doesn't match the specification.
    Response(ParseError),
    /// The metadata of the PDP can't be trusted or used.
    Metadata(String),
    /// A search has more results or pages than the limit.
    TooManyResults,
}

impl Error {
    pub(super) fn new(kind: ErrorKind) -> Error {
        Error {
            kind,
            request_id: None,
            message: None,
            source: None,
        }
    }

    pub(super) fn configuration(why: impl Into<String>) -> Error {
        Error::new(ErrorKind::Configuration(why.into()))
    }

    pub(super) fn metadata(why: impl Into<String>) -> Error {
        Error::new(ErrorKind::Metadata(why.into()))
    }

    pub(super) fn with_source(
        mut self,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Error {
        self.source = Some(Arc::from(source.into()));
        self
    }

    pub(super) fn with_message(mut self, message: String) -> Error {
        self.message = Some(message);
        self
    }

    pub(super) fn of_request(mut self, id: &str) -> Error {
        self.request_id = Some(id.to_string());
        self
    }

    /// Returns the messages of the source error and of its own sources. If the
    /// connection failed after it was established, returns only the first
    /// message, because the others can contain bytes from the PDP, such as the
    /// debug data of an HTTP/2 `GOAWAY` frame.
    fn source_text(&self) -> Option<String> {
        let first = self.source.as_ref()?;
        let mut text = first.to_string();
        let mut source = first.source();
        while let Some(error) = source
            && self.kind != ErrorKind::Transport
        {
            text += &format!(": {error}");
            source = error.source();
        }
        Some(text)
    }

    /// Returns the kind of error.
    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    /// Returns the `X-Request-ID` of the request, or `None` if the error
    /// occurred before the request had one. The client may have failed before
    /// it sent the request.
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }

    /// Returns the start of the body of a response with an error status, up to
    /// 1,024 characters.
    ///
    /// The PDP wrote this text, and it can repeat parts of your request. Look
    /// at it before you log it.
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
}

impl From<ParseError> for Error {
    fn from(error: ParseError) -> Error {
        Error::new(ErrorKind::Response(error))
    }
}

impl From<InvalidUrl> for Error {
    fn from(error: InvalidUrl) -> Error {
        Error::configuration(error.to_string())
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorKind::Configuration(why) => write!(f, "invalid client setting: {why}"),
            ErrorKind::Request(why) => write!(f, "the request can't be sent: {why}"),
            ErrorKind::NotOffered => f.write_str("the PDP doesn't have this API"),
            ErrorKind::Token => f.write_str("there is no bearer token"),
            ErrorKind::Connect => f.write_str("no connection to the PDP"),
            ErrorKind::Timeout => f.write_str("the PDP didn't answer in time"),
            ErrorKind::Transport => f.write_str("the connection to the PDP failed"),
            ErrorKind::Redirect(status) => {
                write!(f, "the PDP answered with a redirect, status {status}")
            }
            ErrorKind::Status(status) => write!(f, "the PDP answered with status {status}"),
            ErrorKind::ContentType => f.write_str("the PDP's response isn't application/json"),
            ErrorKind::ResponseTooLarge => {
                f.write_str("the PDP's response is larger than the limit")
            }
            ErrorKind::NoRequestId => f.write_str(
                "the PDP's response has no X-Request-ID, \
                 which only RequestIdCheck::IfPresent and Off accept",
            ),
            ErrorKind::OtherRequestId => f.write_str(
                "the PDP's response has another X-Request-ID than the request, \
                 which only RequestIdCheck::Off accepts",
            ),
            ErrorKind::Response(error) => write!(f, "the PDP's response isn't valid: {error}"),
            ErrorKind::Metadata(why) => write!(f, "the PDP's metadata can't be used: {why}"),
            ErrorKind::TooManyResults => f.write_str("the search has more results than the limit"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("kind", &self.kind)
            .field("request_id", &self.request_id)
            .field("source", &self.source_text())
            .finish_non_exhaustive()
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source.as_ref() as &(dyn std::error::Error + 'static))
    }
}
