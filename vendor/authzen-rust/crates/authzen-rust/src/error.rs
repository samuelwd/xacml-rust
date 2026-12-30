//! The error that all JSON parsing functions return.

use std::fmt;

/// The reason why a JSON document can't be read as a request, a response, or
/// metadata.
///
/// The error never quotes the document: neither [`Display`](fmt::Display) nor
/// [`Debug`] shows a value or an unknown member name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    code: ParseErrorCode,
    path: String,
    offset: Option<usize>,
}

/// The kinds of [`ParseError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseErrorCode {
    /// The document isn't valid JSON, or has other text after it.
    Syntax,
    /// The document isn't UTF-8, or a string has an unpaired surrogate or a
    /// noncharacter (RFC 7493, section 2.1).
    InvalidUnicode,
    /// A number is too large, too close to zero, or has too many digits for an
    /// IEEE 754 double (RFC 7493, section 2.2). 64-bit integers are accepted, and
    /// stay exact.
    NumberOutOfRange,
    /// An object has two members with the same name (RFC 7493, section 2.3).
    DuplicateMember,
    /// Arrays and objects are nested deeper than the limit.
    TooDeep,
    /// The document has more values than the limit.
    TooManyValues,
    /// A required member is missing.
    Missing,
    /// A member has a different JSON type than the specification requires. For
    /// a required member, `null` is a wrong type. For an optional member,
    /// `null` is the same as an absent member. In a batch, `null` is also a
    /// wrong type for a part that has a default.
    WrongType,
    /// A string that must have a value, such as a `type`, `id`, or `name`, is
    /// empty.
    Empty,
    /// `options.evaluations_semantic` isn't one of the three semantics.
    UnknownSemantic,
    /// Two parts that must agree don't. For example, the number of decisions
    /// doesn't match the number of evaluations.
    Inconsistent,
}

impl ParseErrorCode {
    /// Returns the code as text, for logs.
    pub fn as_str(self) -> &'static str {
        match self {
            ParseErrorCode::Syntax => "syntax",
            ParseErrorCode::InvalidUnicode => "invalid_unicode",
            ParseErrorCode::NumberOutOfRange => "number_out_of_range",
            ParseErrorCode::DuplicateMember => "duplicate_member",
            ParseErrorCode::TooDeep => "too_deep",
            ParseErrorCode::TooManyValues => "too_many_values",
            ParseErrorCode::Missing => "missing",
            ParseErrorCode::WrongType => "wrong_type",
            ParseErrorCode::Empty => "empty",
            ParseErrorCode::UnknownSemantic => "unknown_semantic",
            ParseErrorCode::Inconsistent => "inconsistent",
        }
    }
}

impl ParseError {
    pub(crate) fn at_offset(code: ParseErrorCode, offset: usize) -> ParseError {
        ParseError {
            code,
            path: String::new(),
            offset: Some(offset),
        }
    }

    pub(crate) fn at_path(code: ParseErrorCode, path: String) -> ParseError {
        ParseError {
            code,
            path,
            offset: None,
        }
    }

    /// Returns the kind of error.
    pub fn code(&self) -> ParseErrorCode {
        self.code
    }

    /// Returns the path of the invalid member, for example
    /// `evaluations[2].resource.id`. The path is empty for the document itself
    /// and for an error with an [`offset`](Self::offset).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the position of the error in the document, in bytes from 0.
    /// Returns `None` if the document was parsed but its content is invalid.
    pub fn offset(&self) -> Option<usize> {
        self.offset
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(offset) = self.offset {
            let what = match self.code {
                ParseErrorCode::InvalidUnicode => "invalid Unicode",
                ParseErrorCode::NumberOutOfRange => "a number that double precision can't hold",
                ParseErrorCode::DuplicateMember => "a duplicate member name",
                ParseErrorCode::TooDeep => "arrays and objects nested too deep",
                ParseErrorCode::TooManyValues => "more values than the limit",
                _ => "invalid JSON",
            };
            return write!(f, "{what} at byte {offset}");
        }
        let path = if self.path.is_empty() {
            "the document"
        } else {
            &self.path
        };
        match self.code {
            ParseErrorCode::Missing => write!(f, "{path} is required"),
            ParseErrorCode::WrongType => write!(f, "{path} has the wrong JSON type"),
            ParseErrorCode::Empty => write!(f, "{path} must not be empty"),
            ParseErrorCode::UnknownSemantic => write!(f, "{path} isn't a supported semantic"),
            ParseErrorCode::Inconsistent => write!(f, "{path} contradicts the rest of the message"),
            other => write!(f, "{path}: {}", other.as_str()),
        }
    }
}

impl std::error::Error for ParseError {}
