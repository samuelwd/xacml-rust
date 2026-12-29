//! Reading members out of a parsed document, with the path of each for errors.

use serde_json::{Map, Value};

use crate::{ParseError, ParseErrorCode};

/// Where a value is. Nothing is written until there is an error.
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

/// An object whose members are taken out one by one. What is left over is
/// ignored: "receivers MUST ignore unknown fields" (section 10.1.1).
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

    /// An error about the member `name`.
    pub(crate) fn error(&self, name: &'static str, code: ParseErrorCode) -> ParseError {
        Path::Member(&self.path, name).error(code)
    }

    /// A member read by `read`, or `None` if it is absent or `null`: "A
    /// receiver MUST accept a property whose value is null, and MAY treat it as
    /// absent" (section 11.5, with the errata of 3 December 2026).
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

    /// Whether a member is there and `null`.
    pub(crate) fn is_null(&self, name: &str) -> bool {
        self.members.get(name).is_some_and(Value::is_null)
    }

    /// A member that must be there. `null` reaches `read`, which finds the
    /// wrong type.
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

    /// The members that nothing took.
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

/// A `type`, `id`, or `name`: an empty one identifies nothing.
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

/// A non-negative integer, written without a fraction or an exponent.
pub(crate) fn count(value: Value, path: Path<'_>) -> Result<u64, ParseError> {
    value
        .as_u64()
        .ok_or_else(|| path.error(ParseErrorCode::WrongType))
}
