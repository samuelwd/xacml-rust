//! Text in a record, without a copy where none is needed.

use std::fmt;
use std::sync::Arc;

/// A string in a record: a `&'static str`, an [`Arc<str>`] that many records
/// share, or an owned `Box<str>`. Only the owned form allocates memory for each
/// record.
#[derive(Clone)]
pub struct Text(Kind);

#[derive(Clone)]
enum Kind {
    Static(&'static str),
    Shared(Arc<str>),
    Owned(Box<str>),
}

impl Text {
    /// The string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            Kind::Static(text) => text,
            Kind::Shared(text) => text,
            Kind::Owned(text) => text,
        }
    }

    /// Text from bytes that a client sent, for example an HTTP header. Each
    /// invalid UTF-8 sequence is replaced with U+FFFD.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Text(Kind::Owned(String::from_utf8_lossy(bytes).into()))
    }

    /// Converts an owned text to a shared one, so that a clone allocates no
    /// memory.
    pub(crate) fn shared(self) -> Self {
        match self.0 {
            Kind::Owned(text) => Text(Kind::Shared(text.into())),
            other => Text(other),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.as_str().len()
    }
}

impl From<&'static str> for Text {
    fn from(text: &'static str) -> Self {
        Text(Kind::Static(text))
    }
}

impl From<Arc<str>> for Text {
    fn from(text: Arc<str>) -> Self {
        Text(Kind::Shared(text))
    }
}

impl From<String> for Text {
    fn from(text: String) -> Self {
        Text(Kind::Owned(text.into()))
    }
}

impl From<Box<str>> for Text {
    fn from(text: Box<str>) -> Self {
        Text(Kind::Owned(text))
    }
}

impl PartialEq for Text {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for Text {}

impl fmt::Debug for Text {
    /// Shows only the length, because the privacy settings haven't been applied
    /// to the text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Text({} bytes)", self.len())
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
