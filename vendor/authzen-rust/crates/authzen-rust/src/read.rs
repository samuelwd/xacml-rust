//! Functions that read members of a parsed document, and that record the path
//! of each member for errors.

use serde_json::{Map, Value};

use crate::{ParseError, ParseErrorCode};

/// The position of a value in the document. The path is written as text only if
/// there is an error.
#[derive(Clone, Copy)]
pub(crate) enum Path<'a> {
    Root,
    Member(&'a Path<'a>, &'static str),
    Item(&'a Path<'a>, usize),
}

impl Path<'_> {
    pub(crate) fn error(&self, code: ParseErrorCode) -> ParseError {
        let mut path = String::new();
        self.write(&mut path);
        ParseError::at_path(code, path)
    }

    fn write(&self, out: &mut String) {
        match self {
            Path::Root => {}
            Path::Member(parent, name) => {
                parent.write(out);
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(name);
            }
            Path::Item(parent, index) => {
                parent.write(out);
                out.push_str(&format!("[{index}]"));
            }
        }
    }
}

/// An object whose members are removed as they are read. The remaining members
/// are ignored, unless the caller takes them with [`Object::rest`]: "receivers
/// MUST ignore unknown fields" (section 10.1.1).
pub(crate) struct Object<'a> {
    members: Map<String, Value>,
    path: Path<'a>,
}

impl<'a> Object<'a> {
    pub(crate) fn new(value: Value, path: Path<'a>) -> Result<Object<'a>, ParseError> {
        match value {
            Value::Object(members) => Ok(Object { members, path }),
            _ => Err(path.error(ParseErrorCode::WrongType)),
        }
    }

    pub(crate) fn path(&self) -> &Path<'a> {
        &self.path
    }

    /// Returns an error about the member `name`.
    pub(crate) fn error(&self, name: &'static str, code: ParseErrorCode) -> ParseError {
        Path::Member(&self.path, name).error(code)
    }

    /// Reads a member with `read`, or returns `None` if the member is absent or
    /// `null`: "A receiver MUST accept a property whose value is null, and MAY
    /// treat it as absent" (section 11.5, with the errata of 3 December 2026).
    pub(crate) fn optional<T>(
        &mut self,
        name: &'static str,
        read: impl FnOnce(Value, Path<'_>) -> Result<T, ParseError>,
    ) -> Result<Option<T>, ParseError> {
        match self.members.remove(name) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => read(value, Path::Member(&self.path, name)).map(Some),
        }
    }

    /// Returns whether a member is present and `null`.
    pub(crate) fn is_null(&self, name: &str) -> bool {
        self.members.get(name).is_some_and(Value::is_null)
    }

    /// Reads a required member with `read`. A `null` is passed to `read`, which
    /// returns an error about the wrong type.
    pub(crate) fn required<T>(
        &mut self,
        name: &'static str,
        read: impl FnOnce(Value, Path<'_>) -> Result<T, ParseError>,
    ) -> Result<T, ParseError> {
        let Some(value) = self.members.remove(name) else {
            return Err(self.error(name, ParseErrorCode::Missing));
        };
        read(value, Path::Member(&self.path, name))
    }

    /// Returns the members that weren't read.
    pub(crate) fn rest(self) -> Map<String, Value> {
        self.members
    }
}

pub(crate) fn object(value: Value, path: Path<'_>) -> Result<Map<String, Value>, ParseError> {
    match value {
        Value::Object(members) => Ok(members),
        _ => Err(path.error(ParseErrorCode::WrongType)),
    }
}

pub(crate) fn array(value: Value, path: Path<'_>) -> Result<Vec<Value>, ParseError> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(path.error(ParseErrorCode::WrongType)),
    }
}

pub(crate) fn string(value: Value, path: Path<'_>) -> Result<String, ParseError> {
    match value {
        Value::String(text) => Ok(text),
        _ => Err(path.error(ParseErrorCode::WrongType)),
    }
}

/// Reads a `type`, `id`, or `name`. An empty string is an error, because it
/// identifies nothing.
pub(crate) fn identifier(value: Value, path: Path<'_>) -> Result<String, ParseError> {
    let text = string(value, path)?;
    if text.is_empty() {
        Err(path.error(ParseErrorCode::Empty))
    } else {
        Ok(text)
    }
}

pub(crate) fn boolean(value: Value, path: Path<'_>) -> Result<bool, ParseError> {
    value
        .as_bool()
        .ok_or_else(|| path.error(ParseErrorCode::WrongType))
}

/// Reads a non-negative integer without a fraction or an exponent.
pub(crate) fn count(value: Value, path: Path<'_>) -> Result<u64, ParseError> {
    value
        .as_u64()
        .ok_or_else(|| path.error(ParseErrorCode::WrongType))
}
