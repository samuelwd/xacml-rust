//! The error of everything that reads JSON.

use std::fmt;

/// Why a JSON document can't be read as a request, a response, or metadata.
///
/// It never quotes the document: neither [`Display`](fmt::Display) nor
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
    /// The document isn't JSON, or something follows it.
    Syntax,
    /// The document isn't UTF-8, or a string has an unpaired surrogate or a
    /// noncharacter (RFC 7493, section 2.1).
    InvalidUnicode,
    /// A number that is too large, too close to zero, or has too many digits for
    /// an IEEE 754 double (RFC 7493, section 2.2). Integers of 64 bits are
    /// accepted, and are exact.
    NumberOutOfRange,
    /// An object with two members of the same name (RFC 7493, section 2.3).
    DuplicateMember,
    /// Arrays and objects nested deeper than the limit.
    TooDeep,
    /// The document has more values than the limit.
    TooManyValues,
    /// A required member is missing.
    Missing,
    /// A member has another JSON type than the specification gives it.
    /// `null` is a type of its own for a required member, and the same as an
    /// absent one for an optional member.
    WrongType,
    /// A `type`, `id`, or `name` is the empty string.
    Empty,
    /// `options.evaluations_semantic` isn't one of the three semantics.
    UnknownSemantic,
    /// Two parts that must agree don't: for example, the number of decisions
    /// and the number of evaluations.
    Inconsistent,
}

impl ParseErrorCode {
    /// The code as text, for logs.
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

    /// The kind of error.
    pub fn code(&self) -> ParseErrorCode {
        self.code
    }

    /// The member at fault, for example `evaluations[2].resource.id`. Empty
    /// for the document itself and for an error with an [`offset`](Self::offset).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The byte at which reading stopped, from 0, for a document that isn't
    /// well-formed.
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
