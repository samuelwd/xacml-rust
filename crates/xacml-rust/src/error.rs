//! The errors of the library. Three kinds are kept apart on purpose:
//!
//! - [`LoadError`]: a policy was rejected before it could decide anything.
//! - [`Status`]: an evaluation is "Indeterminate", which is a valid XACML
//!   result.
//! - [`BudgetExceeded`]: the evaluation was stopped, so there is no result.

use std::fmt;
use std::sync::Arc;

use crate::datatype::DataType;
use crate::text::Text;

const LONGEST_MESSAGE: usize = 400;

/// Returns a text of a policy or request in quotation marks, for use in an
/// error message. Only the first 100 characters are kept, because the message
/// can be repeated in each of a thousand results.
pub(crate) fn quoted(text: &str) -> String {
    const LONGEST: usize = 100;
    match text.char_indices().nth(LONGEST) {
        Some((end, _)) => format!("{:?} and so on", &text[..end]),
        None => format!("{text:?}"),
    }
}

/// The status code of a result (section B.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum StatusCode {
    /// No error.
    Ok,
    /// An attribute with `MustBePresent="true"` has no value.
    MissingAttribute,
    /// A value or a request has invalid syntax.
    SyntaxError,
    /// Any other error, such as a division by zero, a failed
    /// [`AttributeProvider`](crate::AttributeProvider), or a request that
    /// exceeds a limit.
    ProcessingError,
}

impl StatusCode {
    /// Returns the XACML identifier, such as
    /// `urn:oasis:names:tc:xacml:1.0:status:ok`.
    pub fn uri(self) -> &'static str {
        match self {
            StatusCode::Ok => "urn:oasis:names:tc:xacml:1.0:status:ok",
            StatusCode::MissingAttribute => "urn:oasis:names:tc:xacml:1.0:status:missing-attribute",
            StatusCode::SyntaxError => "urn:oasis:names:tc:xacml:1.0:status:syntax-error",
            StatusCode::ProcessingError => "urn:oasis:names:tc:xacml:1.0:status:processing-error",
        }
    }
}

/// Identifies an attribute that a policy needs (section 5.58).
///
/// It's in [`Status::missing`](field@Status::missing), and in calls to an
/// [`AttributeProvider`](crate::AttributeProvider).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MissingAttribute {
    /// The attribute category.
    pub category: Text,
    /// The `AttributeId`.
    pub id: Text,
    /// The data type of the values.
    pub data_type: DataType,
    /// The `Issuer`. `None` matches any issuer.
    pub issuer: Option<Text>,
}

impl MissingAttribute {
    /// Creates a `MissingAttribute` that matches any issuer.
    pub fn new(category: impl Into<Text>, id: impl Into<Text>, data_type: DataType) -> Self {
        MissingAttribute { category: category.into(), id: id.into(), data_type, issuer: None }
    }
}

/// The status of a result (section 5.54).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// The status code. It's [`StatusCode::Ok`] if there was no error.
    pub code: StatusCode,
    /// A description of the error. It can quote the policy or the request, so
    /// don't show it to users who can't read those.
    pub message: Text,
    /// The missing attribute, if an `AttributeDesignator` required it.
    pub missing: Option<Arc<MissingAttribute>>,
}

impl Status {
    pub(crate) fn ok() -> Self {
        Self::new(StatusCode::Ok, Text::EMPTY)
    }

    pub(crate) fn new(code: StatusCode, message: impl Into<Text>) -> Self {
        Status { code, message: message.into(), missing: None }
    }

    pub(crate) fn processing(message: impl Into<Text>) -> Self {
        Self::new(StatusCode::ProcessingError, message)
    }

    pub(crate) fn syntax(message: impl Into<Text>) -> Self {
        Self::new(StatusCode::SyntaxError, message)
    }

    pub(crate) fn missing(attribute: Arc<MissingAttribute>) -> Self {
        Status {
            code: StatusCode::MissingAttribute,
            message: "a required attribute is missing".into(),
            missing: Some(attribute),
        }
    }
}

/// The error returned when a text isn't valid for its data type, or when a
/// response can't be written as XML or JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidValue {
    message: Text,
}

impl InvalidValue {
    pub(crate) fn new(message: String) -> Self {
        InvalidValue { message: message.into() }
    }
}

impl fmt::Display for InvalidValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for InvalidValue {}

impl From<&str> for InvalidValue {
    fn from(message: &str) -> Self {
        InvalidValue { message: message.into() }
    }
}

impl From<String> for InvalidValue {
    fn from(message: String) -> Self {
        InvalidValue::new(message)
    }
}

impl From<InvalidValue> for LookupError {
    fn from(error: InvalidValue) -> Self {
        LookupError { message: error.message }
    }
}

impl From<InvalidValue> for Text {
    fn from(error: InvalidValue) -> Self {
        error.message
    }
}

/// The error returned by an [`AttributeProvider`](crate::AttributeProvider), a
/// [`ResourceHierarchy`](crate::ResourceHierarchy), or a
/// [`PolicyProvider`](crate::PolicyProvider) when a lookup fails.
///
/// The message is copied to [`Status::message`], so leave out anything that the
/// client isn't allowed to read. For a `PolicyProvider`, it's copied to
/// [`LoadError::message`] instead.
///
/// # Examples
///
/// ```
/// use xacml_rust::LookupError;
///
/// fn look_up(connected: bool) -> Result<(), LookupError> {
///     if connected { Ok(()) } else { Err("LDAP connection failed".into()) }
/// }
/// assert_eq!(look_up(false).unwrap_err().to_string(), "LDAP connection failed");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupError {
    message: Text,
}

impl LookupError {
    /// Creates an error with a message.
    pub fn new(message: impl Into<Text>) -> Self {
        LookupError { message: message.into() }
    }
}

impl From<&str> for LookupError {
    fn from(message: &str) -> Self {
        Self::new(message)
    }
}

impl From<String> for LookupError {
    fn from(message: String) -> Self {
        Self::new(message)
    }
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LookupError {}

/// The error returned by a [`CustomFunction`](crate::CustomFunction).
///
/// Create one from a text: `Err("unknown device".into())`. The message is copied
/// to [`Status::message`], so leave out anything that the client isn't allowed to
/// read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionError {
    message: Text,
}

impl FunctionError {
    /// Creates an error with a message.
    pub fn new(message: impl Into<Text>) -> Self {
        FunctionError { message: message.into() }
    }
}

impl From<&str> for FunctionError {
    fn from(message: &str) -> Self {
        Self::new(message)
    }
}

impl From<String> for FunctionError {
    fn from(message: String) -> Self {
        Self::new(message)
    }
}

impl From<InvalidValue> for FunctionError {
    fn from(error: InvalidValue) -> Self {
        FunctionError { message: error.message }
    }
}

impl From<FunctionError> for Text {
    fn from(error: FunctionError) -> Self {
        error.message
    }
}

impl fmt::Display for FunctionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FunctionError {}

/// The error returned when an evaluation exceeds its step limit.
///
/// No decision was made, so deny access. Set the limit with
/// [`PdpBuilder::budget`](crate::PdpBuilder::budget).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BudgetExceeded {
    /// The step limit of the call.
    pub limit: u64,
}

impl fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "evaluation stopped after {} steps: no decision was made", self.limit)
    }
}

impl std::error::Error for BudgetExceeded {}

/// The reason why evaluating an expression gave no value. The two cases are
/// separate variants so that a combining algorithm can't mistake a stopped
/// evaluation for an ordinary "Indeterminate" and make a decision anyway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Boxed because a `Status` is large, and nearly every function of an
    /// evaluation returns a `Result` with this type.
    Indeterminate(Box<Status>),
    Stopped(BudgetExceeded),
}

impl From<Status> for Failure {
    fn from(status: Status) -> Self {
        Failure::Indeterminate(Box::new(status))
    }
}

impl From<BudgetExceeded> for Failure {
    fn from(stopped: BudgetExceeded) -> Self {
        Failure::Stopped(stopped)
    }
}

impl Failure {
    /// Returns the status of an "Indeterminate". A stopped evaluation is
    /// returned as an error, so that the caller can pass it on with `?`.
    pub fn status(self) -> Result<Box<Status>, BudgetExceeded> {
        match self {
            Failure::Indeterminate(status) => Ok(status),
            Failure::Stopped(stopped) => Err(stopped),
        }
    }
}

/// The kind of a [`LoadError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadErrorKind {
    /// The document isn't well-formed XML, or it has a DTD.
    Xml,
    /// The policies exceed one of the [`Limits`](crate::Limits) or a
    /// [fixed limit](https://github.com/samuelwd/xacml-rust/blob/main/docs/reference.md#limits).
    Limit,
    /// The document isn't valid XACML 3.0 (sections 5 and 7.19.2), or
    /// [`PdpBuilder`](crate::PdpBuilder) has no root or no algorithm to combine
    /// several.
    Syntax,
    /// An expression has the wrong number or data types of arguments (sections
    /// 7.4 and 7.19.2).
    Type,
    /// The policy uses a function, data type, combining algorithm, or XPath
    /// expression that isn't supported (section 7.19.1).
    Unsupported,
    /// A policy reference has no matching policy or is circular (section 7.15).
    Reference,
    /// A [`CustomFunction`](crate::CustomFunction) or
    /// [`CustomDataType`](crate::CustomDataType) can't be added: its identifier is
    /// already defined or isn't an absolute URI, or a function uses a custom data type that
    /// wasn't added.
    Extension,
    /// The [`PolicyProvider`](crate::PolicyProvider) returned an error, or a
    /// document that isn't the policy it was asked for.
    Provider,
}

/// Identifies a policy document.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyDocument {
    /// A document passed to [`PdpBuilder::root`](crate::PdpBuilder::root),
    /// counting from 1.
    Root(usize),
    /// A document passed to
    /// [`PdpBuilder::reference`](crate::PdpBuilder::reference), counting from 1.
    Reference(usize),
    /// A document of the [`PolicyProvider`](crate::PolicyProvider), with its
    /// [`source`](crate::ProvidedPolicy::with_source). For a
    /// [`PolicyFolder`](crate::PolicyFolder), that's the path of the file.
    /// Without a source, it's the kind of policy and the start of the ID in the
    /// reference, or the place in the list of roots.
    Provided(Text),
}

impl fmt::Display for PolicyDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyDocument::Root(number) => write!(f, "root {number}"),
            PolicyDocument::Reference(number) => write!(f, "reference {number}"),
            PolicyDocument::Provided(source) => write!(f, "{source:?}"),
        }
    }
}

/// The error returned when [`PdpBuilder::build`](crate::PdpBuilder::build) fails.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoadError {
    /// The kind of error.
    pub kind: LoadErrorKind,
    /// A description of the error. It can quote the policy.
    pub message: Text,
    /// The line in the document, starting at 1, if known.
    pub line: Option<u32>,
    /// The document that has the error, if known.
    pub document: Option<PolicyDocument>,
}

impl LoadError {
    pub(crate) fn new(kind: LoadErrorKind, message: impl Into<Text>) -> Self {
        let mut message = message.into();
        // The message can quote a long text of the policy, and can be kept for
        // each of very many references.
        if let Some((end, _)) = message.char_indices().nth(LONGEST_MESSAGE) {
            message = format!("{} and so on", &message[..end]).into();
        }
        LoadError { kind, message, line: None, document: None }
    }

    /// Sets the document that has the error, unless it's already set. An error
    /// in a referenced document already names that document.
    pub(crate) fn within(mut self, document: PolicyDocument) -> Self {
        self.document.get_or_insert(document);
        self
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} error: {}", self.kind, self.message)?;
        match (&self.document, self.line) {
            (Some(document), Some(line)) => write!(f, " (line {line} of {document})"),
            (Some(document), None) => write!(f, " (in {document})"),
            (None, Some(line)) => write!(f, " (line {line})"),
            (None, None) => Ok(()),
        }
    }
}

impl std::error::Error for LoadError {}
